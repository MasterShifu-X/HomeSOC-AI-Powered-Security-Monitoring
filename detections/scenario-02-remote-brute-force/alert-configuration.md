# Alert Configuration – Multiple Failed Remote Login Attempts

## Overview

This document describes the saved-search alert template for Scenario 02. The corresponding SPL detection is:

```text
detections/scenario-02-remote-brute-force/detection.spl
```

The search examines Windows Security failed logon events and aggregates network logons by host, source IP address, and target username.

## Saved-search configuration

Template file:

```text
splunk/saved-searches/remote-brute-force.conf
```

| Setting | Value |
|---|---|
| Saved search name | HomeSOC - Multiple Failed Remote Login Attempts |
| Schedule | Every 1 minute |
| Search earliest time | `-5m` |
| Search latest time | `now` |
| Trigger condition | Number of results greater than 0 |
| Alert severity setting | `4` (Splunk error level) |
| Suppression | Enabled |
| Suppression period | 5 minutes |
| Suppression fields | `host`, `SourceIp`, `TargetUserName` |

The SPL filters Event ID `4625` for Logon Type `3`, aggregates failed attempts, and retains groups with at least five attempts. The SPL detection severity is `HIGH`; this is separate from the Splunk alert severity setting.

## Operational behavior

The scheduled search runs every minute over a five-minute lookback. It returns an aggregated result when a host/source/target group reaches the threshold of at least five failed network logons. The alert template triggers when one or more aggregated results are returned.

Suppression is configured for five minutes using the host, source IP, and target username fields. This is intended to reduce repeated notifications for the same combination.

## Deployment notes

1. Review the SPL in `detection.spl` against the actual Windows Security event format.
2. Confirm the Security sourcetype and index are correct.
3. Validate extraction of `TargetUserName`, `LogonType`, and `SourceIp`.
4. Confirm the threshold and time window are suitable for the environment.
5. Review the schedule and suppression behavior.
6. Import or recreate the saved search using the supported procedure for your Splunk deployment.
7. Configure notification actions separately if required.

This repository file is a configuration template. Its presence does not mean the saved search is installed, enabled, or live in another Splunk instance.
