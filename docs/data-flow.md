# HomeSOC Data Flow

## 1. Overview

HomeSOC combines endpoint telemetry collection, SIEM-based detection,
AI-assisted security analysis, persistent storage, and dashboard
visualization.

This document describes the flow of security data through the
components implemented in the HomeSOC laboratory.

## 2. High-Level Data Flow

```text
Windows 10 VM
(Sysmon and Windows Security Logs)
          |
          v
Splunk Universal Forwarder
          |
          v
Splunk Enterprise
(Collection, Indexing, Detection)
          |
          v
Python Pipeline
          |
          +----------------------+
          |                      |
          v                      v
     Gemini API              SQLite DB
   (AI Analysis)          (Analysis History)
          |                      ^
          v                      |
   Analysis Result --------------+
                                 |
                                 v
                             Flask API
                                 |
                                 v
                              Grafana

NetAlertX --------------------> Grafana
(Network Inventory)
```

## 3. Endpoint Telemetry Collection

The Windows 10 virtual machine is the monitored endpoint.

It generates security events from two main sources:

- Sysmon, including process creation telemetry (Event ID 1).
- Windows Security auditing, including failed logon events
  (Event ID 4625).

The Splunk Universal Forwarder sends the configured Windows event
logs to Splunk Enterprise.

## 4. Splunk Collection and Detection

Splunk Enterprise receives and indexes endpoint events.

The HomeSOC laboratory includes two detection scenarios.

### 4.1 Encoded PowerShell Execution

The first scenario searches Sysmon process creation events for
PowerShell executions whose command line contains
`EncodedCommand`.

The detection is associated with MITRE ATT&CK technique
`T1059.001` (PowerShell).

The detection is a suspicious-activity indicator and does not
automatically establish malicious intent.

### 4.2 Multiple Failed Remote Login Attempts

The second scenario searches Windows Security Event ID`4625`
for failed network logons.

It extracts the target username, logon type, and source IP address.
The query aggregates failed attempts by host, source IP, and
target username.

The detection threshold is at least five failed remote logons
within the configured five-minute search window.

The scenario is associated with MITRE ATT&CK technique`T1110`
(Brute Force).

A failed logon indicates an unsuccessful authentication attempt;
it does not prove that an account was compromised.

## 5. Python Pipeline

The Python pipeline retrieves detection events from the Splunk
REST API.

The main orchestration script is:

`scripts/run_pipeline.py`

The pipeline performs the following operations:

1. Retrieves events for the configured detection scenarios.
2. Checks whether an event has already been analyzed.
3. Sanitizes selected endpoint-identifying values before AI analysis.
4. Sends the event context to the AI analyzer.
5. Stores the event and analysis result in SQLite.

The event deduplication mechanism uses an event key to avoid
reprocessing events that have already been stored.

## 6. AI-Powered Analysis

The AI analyzer is implemented in:

`scripts/ai_analyzer.py`

It sends the security event context to the Google Gemini API.

The expected structured analysis contains:

- Risk score.
- Risk level.
- Alert name.
- Summary.
- MITRE ATT&CK techniques.
- Recommended actions.
- Confidence.

The AI analysis provides additional context for investigation.
It is not a replacement for validating the underlying event
evidence or making an analyst's final decision.

The detection severity assigned by Splunk and the AI-generated
risk assessment are separate values and should not be treated
as interchangeable.

## 7. Database Storage

The database layer is implemented in:

`scripts/database.py`

Analysis results are stored in the local SQLite database:

` data/analysis_history.db`

The database stores information such as:

- Event timestamp and hostname.
- Event ID and process information.
- Detection name and relevant event fields.
- AI risk score and risk level.
- Analysis summary.
- MITRE techniques.
- Recommended actions.
- Analysis confidence.
- Analysis timestamp.

The database supports retrieving the latest analysis and
historical analysis records.

The local database file is excluded from the public repository.

## 8. Flask API

The Flask application is implemented in:

` api/app.py`

It exposes analysis data through the following endpoints:

| Endpoint | Purpose |
|---|---|
|`/api/health` | Checks API availability |
|`/api/latest` | Retrieves the latest analysis |
|`/api/history` | Retrieves historical analysis records |

The API listens on`127.0.0.1:5000` in the current laboratory
configuration.

Grafana uses the API to retrieve AI analysis information.

## 9. Grafana Visualization

Grafana presents information from the HomeSOC data sources.

The dashboard includes panels for:

- Network device inventory from NetAlertX.
- Online device status.
- Latest Windows events from Splunk.
- Sysmon file activity.
- Latest Gemini risk assessment.
- Latest alert name and AI summary.
- Analysis history.

The dashboard uses Grafana Infinity datasource integrations.
Datasource endpoints and authentication must be configured
for the target environment.

## 10. Network Monitoring Flow

NetAlertX provides network device inventory and status information.

This information is made available to Grafana through the
configured NetAlertX datasource integration.

This network monitoring flow is separate from the Windows
endpoint detection and Gemini analysis pipeline.

## 11. Data Flow Summary

| Stage | Component | Responsibility |
|---|---|---|
| 1 | Windows 10 VM | Generates endpoint security events |
| 2 | Splunk Universal Forwarder | Forwards configured event logs |
| 3 | Splunk Enterprise | Collects, indexes, and detects events |
| 4 | Python Pipeline | Retrieves and processes detection results |
| 5 | Gemini API | Provides contextual AI analysis |
| 6 | SQLite | Stores analysis history |
| 7 | Flask API | Exposes analysis data |
| 8 | Grafana | Visualizes security and analysis information |
| 9 | NetAlertX | Provides network device inventory |

## 12. Security and Interpretation Notes

- Detection results should be validated against the original event
  evidence.
- AI-generated risk assessments are contextual recommendations,
  not proof of compromise.
- Keep API credentials and authentication tokens outside the
  public repository.
- Avoid publishing raw endpoint identifiers or sensitive event data.
- Configure datasource authentication securely in the deployment
  environment.
