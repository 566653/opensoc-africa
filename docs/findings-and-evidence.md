# Understanding findings and evidence

OpenSOC Africa converts imported security events into a compact triage report. A finding is a lead for an analyst to validate, not a verdict that an account or host is compromised.

## Report-level fields

| Field | Meaning |
| --- | --- |
| schema_version | Version of the JSON report structure. |
| generated_at | Local-time ISO 8601 timestamp when the report was generated, including its UTC offset. |
| events_analyzed | Number of input event records processed in this run. |
| findings_count | Number of findings emitted by the enabled heuristic rules. |
| findings | Array of findings; it can be empty even when events were processed. |
| limitations | Caveats that apply to interpreting this report. |

## Finding fields

| Field | Meaning |
| --- | --- |
| rule_id | Stable identifier for the detection that produced the finding. Use it when searching documentation or grouping findings. |
| severity | Triage priority (high, medium, low, or info where used). It is not a probability or proof of impact. |
| title | Short human-readable description of the detected pattern. |
| evidence | Small set of source fields supporting the finding, such as source IP and count. Missing fields are not inferred. |
| recommendation | Suggested defensive validation or follow-up. It is guidance, not an automatic response. |

The current analyzer's repeated failed-logon findings include source_ip and count_in_input_batch in evidence. The count is the number of matching records in the file or iterable passed to this run. It is not a rolling time window, and events are not correlated across separate runs. The current SSH rule uses the same batch-based approach for normalized event ID 10002.

## Synthetic example

Input: five normalized failed SSH events from the documentation-only address 198.51.100.44, each using event_id 10002.

Illustrative finding (the timestamp and report metadata are omitted because they are generated at runtime):

~~~json
{
  "rule_id": "SSH-AUTH-REPEATED-FAILURE",
  "severity": "high",
  "title": "Repeated failed SSH authentications from one source",
  "evidence": {
    "source_ip": "198.51.100.44",
    "count_in_input_batch": 5
  },
  "recommendation": "Review SSH authentication records, confirm account ownership and validate context before taking containment action."
}
~~~

## How to triage responsibly

1. Confirm the host, account, source address and time against the original authorized log source.
2. Check whether the activity matches a known administrator, automation job, scanner or expected operational change.
3. Review surrounding successful and failed events; the current rule does not provide a time-window correlation.
4. Record the analyst's conclusion and supporting context before escalating or taking containment action.
5. Tune thresholds only after reviewing representative benign and suspicious samples.

## Limitations and safe use

- A heuristic finding is not proof of compromise, malicious intent or attribution.
- A missing evidence field means it was not present in the input event; it must not be guessed.
- Severity describes triage priority, not confidence.
- The analyzer is a local starter toolkit, not a production SIEM, EDR, managed SOC or guarantee of threat detection.
- Human validation is required. Do not automate blocking, account disabling or other disruptive actions from these findings alone.
- Use synthetic, public or explicitly authorized and sanitized records. Never commit credentials, personal data or production logs.
