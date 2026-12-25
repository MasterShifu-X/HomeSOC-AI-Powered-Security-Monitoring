# Investigation Guide – Suspicious Encoded PowerShell Execution

## Detection summary

Scenario 01 identifies Sysmon process creation events (`EventCode=1`) where the process image matches PowerShell and the command line contains `EncodedCommand`.

| Attribute | Value |
|---|---|
| Data source | Sysmon Operational |
| Event ID | 1 – Process Create |
| Detection name | Suspicious Encoded PowerShell Execution |
| Detection severity | MEDIUM |
| MITRE ATT&CK | T1059.001 – PowerShell |
| Search window | 15 minutes |
| Result limit | 10 events |

Detection SPL:

```text
detections/scenario-01-encoded-powershell/detection.spl
```

## Investigation workflow

1. **Confirm the event.** Verify the timestamp, host, Event ID, process image, and command line in the original Sysmon event.
2. **Review the command line.** Determine whether the encoded-command parameter is present and preserve the original command-line evidence for authorized analysis.
3. **Inspect process context.** Review `ParentImage`, `User`, `ProcessId`, and `ProcessGuid`. Consider whether the parent process and account are expected for the endpoint.
4. **Correlate surrounding activity.** Check nearby process creation, network connection, file creation, and relevant Windows Security events for related behavior.
5. **Assess context.** Consider whether the activity corresponds to an approved administrative script, software deployment, management tool, or other expected operation.
6. **Record the conclusion.** Document the evidence, analyst reasoning, confidence, and any follow-up required.

## Evidence to record

- Event timestamp and endpoint hostname.
- Process image and complete command line.
- Parent process image.
- User/account context.
- Process ID and Process GUID.
- Related events and their timestamps.
- Whether the activity is expected and the basis for that assessment.

## Interpretation and limitations

Encoded PowerShell is not automatically malicious. Administrators and legitimate software may use encoded commands. The detection is an investigation lead and does not establish malicious intent or successful compromise by itself.

The search is based on process creation telemetry and a command-line indicator. It may miss activity when Sysmon process creation events are unavailable, fields are not populated as expected, or the command uses a different invocation pattern.

## MITRE ATT&CK

The detection is associated with **T1059.001 – PowerShell** because it identifies PowerShell execution. The mapping describes the technique context; it is not proof that an adversary performed the activity.
