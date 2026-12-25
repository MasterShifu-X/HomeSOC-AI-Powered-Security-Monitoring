# Alert Configuration – Suspicious Encoded PowerShell Execution

## Overview

This document describes the saved-search alert template for Scenario 01. The corresponding SPL detection is:

```text
detections/scenario-01-encoded-powershell/detection.spl
```

The scenario searches Sysmon process creation events for PowerShell command lines containing the `EncodedCommand` indicator.

## Saved-search configuration

Template file:

```text
splunk/saved-searches/encoded-powershell.conf
```

| Setting | Value |
|---|---|
| Saved search name | HomeSOC - Suspicious Encoded PowerShell |
| Schedule | Every 5 minutes |
| Search earliest time | `-15m` |
| Search latest time | `now` |
| Trigger condition | Number of events greater than 0 |
| Alert severity setting | `3` (Splunk warning level) |
| Suppression | Enabled |
| Suppression period | 5 minutes |
| Suppression field | `host` |

The SPL also assigns the detection fields `Detection_Name`, `Severity`, and `MITRE_Technique`. These are search-result fields and are distinct from Splunk's alert severity setting.

## Operational behavior

The scheduled search evaluates a 15-minute lookback every five minutes. An alert is eligible to trigger when the search returns at least one event. Suppression is configured for five minutes using `host` as the suppression field.

Because suppression is keyed only by host, another matching event from the same host may be suppressed during the suppression period. This reduces repeated notifications but can also hide separate detections from that host during the same interval.

## Deployment notes

1. Review the SPL in `detection.spl` in the target Splunk environment.
2. Confirm the index and Sysmon sourcetype match the endpoint data.
3. Validate the search results before enabling a scheduled alert.
4. Review the schedule, time window, severity, and suppression behavior for the environment.
5. Import or recreate the saved search using your Splunk deployment's supported procedure.
6. Confirm the alert action and notification destination separately if notifications are required.

This repository file is a configuration template. Its presence does not mean the saved search is installed, enabled, or live in another Splunk instance.
