# Investigation Guide – Multiple Failed Remote Login Attempts

## Detection summary

Scenario 02 identifies groups of failed Windows network logons. It searches Event ID `4625`, extracts the target username, logon type, and source network address, filters for Logon Type `3`, and aggregates events by host, source IP, and target username.

| Attribute | Value |
|---|---|
| Data source | Windows Security |
| Event ID | 4625 – An account failed to log on |
| Logon type | 3 – Network |
| Threshold | At least 5 failed attempts |
| Search window | 5 minutes |
| Detection name | Multiple Failed Remote Login Attempts |
| Detection severity | HIGH |
| MITRE ATT&CK | T1110 – Brute Force |

Detection SPL:

```text
detections/scenario-02-remote-brute-force/detection.spl
```

## Investigation workflow

1. **Validate the aggregation.** Confirm the endpoint, source IP, target username, failed-attempt count, first attempt, and last attempt.
2. **Review the source.** Determine whether the source address belongs to an expected workstation, server, management system, or an unknown source in the lab.
3. **Review the target account.** Establish whether the account is valid, expected to be accessed remotely, disabled, stale, or associated with a service.
4. **Inspect the original events.** Review the underlying Event ID 4625 records and relevant failure details. Do not rely only on the aggregated result.
5. **Correlate related activity.** Look for successful logons, additional failed logons, account lockout events, and other activity involving the same host, source, or account.
6. **Assess benign explanations.** Consider mistyped credentials, stale stored credentials, scheduled tasks, services, and misconfigured applications.
7. **Document the outcome.** Record supporting evidence, analyst reasoning, confidence, and any escalation or follow-up.

## Evidence to record

- Hostname and event time range.
- Source IP address.
- Target username.
- Failed-attempt count.
- First and last attempt timestamps.
- Relevant original Event ID 4625 records and failure details.
- Any correlated successful logons or account lockout events.
- Analyst conclusion and supporting evidence.

## Interpretation and limitations

Repeated failed network logons may be consistent with password guessing or brute-force activity, but they can also result from stale credentials, misconfigured services, or repeated user errors. Event ID 4625 alone does not prove an attack or successful compromise.

The detection depends on the event fields being extracted correctly from the Windows Security event data. Validate the `rex` field extractions against the actual event format in the target environment. Events with missing or unavailable source network addresses are excluded by the search.

## MITRE ATT&CK

The detection is associated with **T1110 – Brute Force** because repeated failed authentication attempts can be relevant to brute-force behavior. The mapping is a detection context, not proof that an adversary is responsible.
