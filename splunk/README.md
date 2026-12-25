# HomeSOC Splunk Integration

## Overview

Splunk Enterprise is the SIEM component of HomeSOC. It receives Windows endpoint telemetry forwarded by Splunk Universal Forwarder, indexes the events, and runs searches to identify suspicious activity.

The current project documents two detection scenarios:

1. Suspicious Encoded PowerShell Execution.
2. Multiple Failed Remote Login Attempts.

## Lab configuration

The documented lab uses the following Splunk endpoints:

| Component | Address / Port | Purpose |
|---|---|---|
| Splunk Web | Port `8000` | Web interface |
| Splunk Management | Port `8089` | REST API used by the Python pipeline |
| Splunk Receiving | Port `9997` | Receives forwarded endpoint events |

The pipeline configuration is supplied through environment variables:

| Variable | Purpose |
|---|---|
| `SPLUNK_HOST` | Splunk server hostname or address |
| `SPLUNK_PORT` | Splunk management port |
| `SPLUNK_INDEX` | Index searched by the pipeline |
| `SPLUNK_USERNAME` | Splunk account username |
| `SPLUNK_PASSWORD` | Splunk account password |

Use `.env.example` as a template. Store actual credentials in a local `.env` file and never commit that file.

## Detection searches

### Scenario 01 – Suspicious Encoded PowerShell Execution

File:

```text
detections/scenario-01-encoded-powershell/detection.spl
```

The search looks for Sysmon process creation events (`EventCode=1`) where the process image is PowerShell and the command line contains `EncodedCommand`.

| Attribute | Configuration |
|---|---|
| Sourcetype | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` |
| Event code | `1` |
| Search window | 15 minutes |
| Result limit | 10 |
| Detection name | Suspicious Encoded PowerShell Execution |
| Detection severity | MEDIUM |
| MITRE ATT&CK | T1059.001 |

### Scenario 02 – Multiple Failed Remote Login Attempts

File:

```text
detections/scenario-02-remote-brute-force/detection.spl
```

The search examines Windows Security failed logon events (`EventCode=4625`), filters for network logons (`LogonType=3`), groups attempts by host, source IP, and target username, and returns groups with at least five failed attempts in the five-minute search window.

| Attribute | Configuration |
|---|---|
| Sourcetype | `WinEventLog:Security` |
| Event code | `4625` |
| Logon type | `3` (Network) |
| Search window | 5 minutes |
| Threshold | At least 5 failed attempts |
| Detection name | Multiple Failed Remote Login Attempts |
| Detection severity | HIGH |
| MITRE ATT&CK | T1110 |

## Saved-search alert templates

Example Splunk saved-search configuration files are provided in:

```text
splunk/saved-searches/
```

- `encoded-powershell.conf`
- `remote-brute-force.conf`

These files document scheduled-search and alert settings for the two scenarios. Review and adapt the settings to the target Splunk deployment before importing or enabling them. They are repository templates; their presence does not mean they are installed or active in another Splunk instance.

The templates use scheduled searches and suppression settings to reduce repeated notifications. The SPL detection severity field and Splunk alert severity setting are separate configuration values.

## Python integration

The Python pipeline uses the Splunk REST API to retrieve matching events. The relevant implementation is in:

```text
scripts/run_pipeline.py
```

The standalone event-fetching utility is:

```text
scripts/fetch_splunk_events.py
```

The pipeline uses the Splunk connection variables from `.env`, checks for previously analyzed events, and passes new matching events to the analysis component.

## Validation notes

- Confirm that the Windows endpoint is forwarding the expected event sources.
- Confirm that the relevant index and sourcetypes match the actual data.
- Run each SPL search in Splunk Search before configuring a scheduled alert.
- Review extracted fields, especially the source IP and target username in Scenario 02.
- Validate thresholds and time windows against the environment's normal activity.
- Treat detections as investigation leads, not proof of compromise.

See the scenario-specific `investigation.md` and `alert-configuration.md` files under `detections/` for additional notes.
