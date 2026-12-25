# Detection Test and Validation Guide

## Purpose

This document describes validation checks for the two HomeSOC detection scenarios. It provides test objectives, expected search behavior, and operational checks for reviewing the SPL in a Splunk lab.

These are test procedures and expected outcomes. A test should only be marked as passed after it has been executed and its result recorded.

## Test Environment and Preconditions

Before running the tests, confirm that:

- Splunk Enterprise is running and accessible.
- The `vm-win10` index contains the relevant Windows endpoint events.
- Sysmon process creation events are being ingested for Scenario 01.
- Windows Security events are being ingested for Scenario 02.
- The sourcetypes match the values used in the detection SPL.
- The analyst has permission to search the relevant index.

Detection files:

- `detections/scenario-01-encoded-powershell/detection.spl`
- `detections/scenario-02-remote-brute-force/detection.spl`

## Scenario 01 – Suspicious Encoded PowerShell Execution

### Detection objective

Identify Sysmon process creation events where the process image matches PowerShell and the command line contains the `EncodedCommand` indicator.

### Test cases

| Test ID | Validation | Expected result |
|---|---|---|
| S01-T01 | Search the relevant time range when matching PowerShell process events are present. | Matching events are returned. |
| S01-T02 | Review a returned event's `Image` and `CommandLine` fields. | The image matches PowerShell and the command line contains `EncodedCommand`. |
| S01-T03 | Review the detection metadata. | `Detection_Name`, `Severity`, and `MITRE_Technique` show the values defined in the SPL. |
| S01-T04 | Search a time range with no matching events. | No detection results are returned. |
| S01-T05 | Review the result limit. | The search returns no more than 10 events. |

### Expected detection fields

| Field | Expected value |
|---|---|
| `Detection_Name` | `Suspicious Encoded PowerShell Execution` |
| `Severity` | `MEDIUM` |
| `MITRE_Technique` | `T1059.001` |

### Validation notes

- Confirm that the Sysmon sourcetype and index are correct.
- Confirm that the `Image` and `CommandLine` fields are populated as expected.
- The search uses a 15-minute lookback and returns up to 10 matching events.
- Encoded PowerShell is not automatically malicious. Validate the process context and investigate the command line before drawing a conclusion.

## Scenario 02 – Multiple Failed Remote Login Attempts

### Detection objective

Identify groups of failed Windows network logons where at least five Event ID 4625 events occur within the five-minute search window for the same host, source IP address, and target username.

### Test cases

| Test ID | Validation | Expected result |
|---|---|---|
| S02-T01 | Search a time range containing at least five matching failed network logons for the same host, source IP, and target username. | An aggregated result is returned for that group. |
| S02-T02 | Review the extracted `LogonType` field. | The result is based on Logon Type `3`. |
| S02-T03 | Review the extracted source address and target username. | `SourceIp` and `TargetUserName` identify the group used for aggregation. |
| S02-T04 | Review a group with fewer than five matching attempts. | The group is excluded by the threshold condition. |
| S02-T05 | Review the detection metadata. | The detection name, severity, and MITRE technique match the values defined in the SPL. |
| S02-T06 | Review events with missing or `-` source addresses. | Those events are excluded by the source-address filter. |

### Expected detection fields

| Field | Expected value |
|---|---|
| `Detection_Name` | `Multiple Failed Remote Login Attempts` |
| `Severity` | `HIGH` |
| `MITRE_Technique` | `T1110` |
| `FailedAttempts` threshold | At least `5` |
| `LogonType` | `3` |

### Validation notes

- Confirm that the Windows Security sourcetype and index are correct.
- Validate the `rex` extractions against the actual raw Event ID 4625 format.
- The search uses a five-minute lookback and aggregates by host, source IP, and target username.
- A failed logon does not prove that an attack occurred or that an account was compromised. Check related events and operational context.

## Alert Configuration Validation

The alert configuration files are templates:

- `splunk/saved-searches/encoded-powershell.conf`
- `splunk/saved-searches/remote-brute-force.conf`

When deploying or recreating the saved searches in Splunk, review:

1. Search query and index.
2. Schedule and time range.
3. Trigger condition.
4. Splunk alert severity.
5. Suppression period and suppression fields.
6. Alert actions and notification destinations, if configured.

The `Severity` field assigned in SPL is distinct from the Splunk alert severity setting. The presence of a configuration file in this repository does not establish that the saved search is installed, enabled, or operational in a Splunk instance.

## Recording Test Results

After executing each test, record the outcome in your test notes or issue tracker. Use the following status definitions:

- **PASS** – The observed result matches the expected result.
- **FAIL** – The observed result does not match the expected result.
- **NOT RUN** – The test has not been executed.
- **BLOCKED** – The test cannot be executed because a prerequisite is unavailable.

Do not mark a test as PASS based only on the expected result described in this document.

## Overall Validation Summary

The two detection scenarios cover:

- Sysmon process creation telemetry for encoded PowerShell indicators.
- Windows Security failed network logons aggregated by host, source IP, and target username.
- Detection metadata and MITRE ATT&CK technique references.
- Search thresholds, time windows, and alert-template settings.

Detection quality depends on event ingestion, field extraction, search configuration, and the context of the endpoint activity. Analysts should validate the underlying events before treating an alert as evidence of malicious activity.
