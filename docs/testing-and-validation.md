# HomeSOC Testing and Validation

## 1. Overview

This document describes the tests and validation activities performed
for the HomeSOC project.

The validation covers the Python database layer, Flask API, detection
logic, Splunk integration, AI analysis workflow, and Grafana dashboard.

Test results should be interpreted according to the scope of each test.
Passing unit tests does not by itself prove that every external
integration is functioning correctly.

## 2. Test Environment

The development and laboratory environment includes:

| Component | Configuration |
|---|---|
| Host OS | Ubuntu 24.04.5 LTS |
| Python | 3.12.3 |
| SIEM | Splunk Enterprise |
| Endpoint | Windows 10 VM |
| Endpoint Telemetry | Sysmon and Windows Security Logs |
| AI Service | Google Gemini API |
| Database | SQLite |
| Backend API | Flask |
| Visualization | Grafana |
| Network Monitoring | NetAlertX |

## 3. Automated Python Tests

The project includes automated tests for the database and Flask API.

Run the test suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

The recorded test run completed with:

**9 tests passed.**

### 3.1 Database Tests

Database tests are located in:

`tests/test_database.py`

They validate database-related functionality using a temporary
test database rather than relying on the local production database.

### 3.2 API Tests

API tests are located in:

`tests/test_api.py`

They use Flask's test client and mocks to validate API behavior
without requiring live external services.

## 4. Python Compilation Check

Python source files were checked using:

```bash
python -m compileall -q scripts api tests
```

The command completed without reported compilation errors.

This check validates Python syntax and bytecode compilation.
It does not verify runtime behavior or external service connectivity.

## 5. Detection Scenario Validation

Two detection scenarios are included in the HomeSOC laboratory.

### 5.1 Scenario 01: Encoded PowerShell Execution

**Objective:** Identify PowerShell process creation events whose
command line contains an encoded-command indicator.

| Attribute | Value |
|---|---|
| Event source | Sysmon |
| Event ID | 1 |
| Process | `powershell.exe` |
| Detection indicator | `EncodedCommand` |
| MITRE ATT&CK | T1059.001 |
| Detection severity | MEDIUM |

**Validation procedure:**

1. Generate a controlled encoded PowerShell execution in the
   authorized Windows test VM.
2. Confirm that Sysmon records the process creation event.
3. Confirm that the event is forwarded to Splunk.
4. Run the scenario detection search.
5. Verify that the event matches the detection conditions.

**Expected result:** A matching event is returned by the Splunk
detection search.

An encoded command is a detection indicator, not conclusive
evidence of malicious activity.

### 5.2 Scenario 02: Multiple Failed Remote Login Attempts

**Objective:** Identify repeated failed remote network logons.

| Attribute | Value |
|---|---|
| Event source | Windows Security |
| Event ID | 4625 |
| Logon type | 3 |
| Threshold | At least 5 failures |
| Search window | 5 minutes |
| MITRE ATT&CK | T1110 |
| Detection severity | HIGH |

**Validation procedure:**

1. Perform controlled failed remote authentication attempts
   against the authorized Windows test VM.
2. Confirm that Windows Security records Event ID 4625.
3. Confirm that the events are forwarded to Splunk.
4. Run the scenario detection search.
5. Verify the extracted source IP, target username, and
   failed-attempt count.
6. Confirm that the threshold is met within the search window.

**Expected result:** A detection result is returned when at least
five qualifying failed network logons are aggregated within
the configured five-minute window.

Failed authentication attempts do not establish that an account
was successfully compromised.

## 6. Splunk Integration

The Python pipeline communicates with Splunk through its REST API.

The laboratory configuration uses:

| Port | Purpose |
|---|---|
| 8000 | Splunk Web |
| 8089 | Splunk Management API |
| 9997 | Splunk receiving port |

The following checks were performed in the laboratory:

- Splunk process was present.
- Splunk Web port 8000 was listening.
- Splunk management port 8089 was listening.
- Splunk receiving port 9997 was listening.

These checks confirm process and listening-port availability.
They do not independently validate every search, input, or
forwarder configuration.

## 7. AI Analysis Validation

The AI analyzer sends security event context to the Google Gemini API.

The expected analysis structure contains:

- `risk_score`
- `risk_level`
- `alert_name`
- `summary`
- `mitre_techniques`
- `recommended_actions`
- `confidence`

The analyzer validates the expected response fields and types.

AI results should be reviewed against the original event evidence.
The AI risk assessment is separate from the severity assigned
by the Splunk detection rule.

## 8. Database and API Validation

The SQLite database stores security analysis records.

The Flask API exposes the following endpoints:

| Endpoint | Validation purpose |
|---|---|
| `/api/health` | API health response |
| `/api/latest` | Latest analysis retrieval |
| `/api/history` | Historical analysis retrieval |

The automated API tests use mocks for controlled test conditions.
Live integration with the database and external services should
also be checked in the deployment environment.

## 9. Grafana Dashboard Validation

The exported dashboard is located at:

`grafana/dashboard/homesoc-dashboard.json`

The JSON file was validated using:

```bash
python -m json.tool grafana/dashboard/homesoc-dashboard.json > /dev/null
```

The command completed successfully.

The dashboard export contains 10 elements:

1. NetAlertX – Device Inventory
2. Online Devices
3. Device Status
4. Latest Windows Events
5. Sysmon File Activity Events
6. Sysmon File Activity Details
7. Latest Gemini Risk
8. Latest Alert Name
9. Latest AI Summary
10. Analysis History

Dashboard JSON validation confirms that the file is valid JSON.
It does not guarantee that datasource references, authentication,
or every panel query will work in another Grafana environment.

## 10. Validation Evidence

Screenshots are provided in:

`docs/screenshots/`

The current evidence includes:

- `encoded-powershell-detection.png`
- `remote-brute-forced-detection.png`
- `encoded-powershell-alert.png`
- `remote-brute-forced-alert.png`
- `grafana-dashboard.png`

The architecture diagram is located at:

`docs/architecture/homesoc-architecture.png`

These images document the architecture, detection results,
alert configurations, and Grafana dashboard.

## 11. Limitations

- Unit tests do not replace end-to-end integration testing.
- External API availability and response behavior may change.
- Detection quality depends on event collection and field extraction.
- AI analysis may be incomplete or incorrect and requires analyst review.
- Dashboard functionality depends on datasource configuration.
- Results from a home laboratory should not be interpreted as
  production SOC performance measurements.

## 12. Reproducing the Automated Tests

From the repository root, activate the Python environment,
install the dependencies, and run:

```bash
python -m unittest discover -s tests -v
python -m compileall -q scripts api tests
python -m json.tool grafana/dashboard/homesoc-dashboard.json > /dev/null
```

Review the command output to confirm that the automated tests,
Python compilation, and dashboard JSON validation complete
without errors.
