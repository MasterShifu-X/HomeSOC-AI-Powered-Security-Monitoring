# 🛡️ HomeSOC – AI-Powered Security Monitoring

An AI-assisted Security Operations Center (SOC) lab combining **Splunk Enterprise**, **Sysmon**, **Python**, **Google Gemini**, **SQLite**, **Flask**, and **Grafana** to detect, investigate, and visualize suspicious Windows security activity.

HomeSOC demonstrates a practical security monitoring workflow: collect endpoint logs, identify suspicious activity using Splunk detections, enrich selected events with AI-assisted analysis, store investigation results, and display security insights through a Grafana dashboard.

> **Project type:** Personal cybersecurity home lab / portfolio project  
> **Primary focus:** Security monitoring, detection engineering, SIEM, and AI-assisted alert analysis

---

## 📌 Overview

HomeSOC demonstrates how a small SOC workflow can be implemented in a home lab environment. Splunk acts as the SIEM platform and receives Windows endpoint telemetry. Detection searches identify suspicious activity, while a Python pipeline retrieves matching events and sends relevant evidence to the Gemini API for structured analysis.

The analysis is stored in a local SQLite database and exposed through a Flask API. Grafana provides a centralized view of endpoint activity, detection context, AI-generated risk assessments, and analysis history.

The AI component is intended to **support analyst triage**, not replace human investigation or make definitive compromise determinations.

---

## 🧪 Lab Environment

| Component | Description |
|---|---|
| Host operating system | Ubuntu 24.04.5 LTS |
| SIEM | Splunk Enterprise |
| Endpoint | Windows 10 virtual machine |
| Endpoint telemetry | Sysmon and Splunk Universal Forwarder |
| Analysis language | Python 3.12 |
| AI model | Google Gemini API |
| Application API | Flask |
| Database | SQLite |
| Visualization | Grafana |
| Network inventory | NetAlertX |
| Grafana data integration | Infinity datasource plugin |

### Main services and ports

| Service | Port | Purpose |
|---|---:|---|
| Splunk Web | 8000 | SIEM web interface |
| Splunk Management | 8089 | Splunk REST API |
| Splunk Receiving | 9997 | Forwarded endpoint events |
| Flask API | 5000 | HomeSOC analysis API |
| Grafana | 3000 | Dashboard visualization |

Ports and addresses may differ in another deployment.

---

## 🎯 Objectives

- Build a practical home SOC monitoring environment.
- Collect Windows endpoint telemetry using Sysmon and Splunk Universal Forwarder.
- Create Splunk detections for suspicious PowerShell execution and repeated remote login failures.
- Map detection scenarios to relevant MITRE ATT&CK techniques.
- Use Gemini to produce structured, evidence-based security analysis.
- Store analysis results and investigation history in SQLite.
- Expose analysis data through a Flask REST API.
- Visualize endpoint activity and AI-assisted analysis in Grafana.
- Document the detection and validation process for reproducibility.

---

## 🏗️ Architecture

The following diagram illustrates the main HomeSOC components and their data flow.

![HomeSOC Architecture](docs/architecture/homesoc-architecture.png)

### Architecture components

1. **Windows endpoint:** Generates Windows Security and Sysmon events.
2. **Splunk Universal Forwarder:** Forwards endpoint logs to Splunk Enterprise.
3. **Splunk Enterprise:** Stores events and runs detection searches.
4. **Python pipeline:** Retrieves detection results and coordinates analysis.
5. **Google Gemini API:** Analyzes selected event evidence and returns structured results.
6. **SQLite:** Stores security events and analysis history.
7. **Flask API:** Provides endpoints for retrieving stored analysis.
8. **Grafana:** Displays security events, risk information, summaries, and analysis history.
9. **NetAlertX:** Supplies network inventory information displayed in Grafana.

---

## ⚠️ Detection Scenarios

HomeSOC currently documents two Windows security detection scenarios.

### Scenario 01 – Suspicious Encoded PowerShell Execution

**Objective:** Identify PowerShell process creation events whose command line contains an encoded-command indicator.

| Attribute | Value |
|---|---|
| Data source | Sysmon Operational |
| Event ID | 1 – Process Create |
| Detection condition | `powershell.exe` with `EncodedCommand` in the command line |
| Detection severity | MEDIUM |
| MITRE ATT&CK | T1059.001 – PowerShell |
| Search window | Last 15 minutes |
| Result limit | 10 events |

**Detection SPL:**

```spl
search index=vm-win10
sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
earliest=-15m
EventCode=1
| where like(lower(Image), "%powershell.exe")
| where match(CommandLine, "(?i)EncodedCommand")
| eval Detection_Name="Suspicious Encoded PowerShell Execution"
| eval Severity="MEDIUM"
| eval MITRE_Technique="T1059.001"
| sort - _time
| head 10
| table _time host EventCode Image CommandLine ParentImage User ProcessId ProcessGuid Detection_Name Severity MITRE_Technique
```

**Investigation note:** Encoded PowerShell is not automatically malicious. Review the command line, parent process, user context, execution time, and surrounding endpoint activity before deciding whether the activity is suspicious.

### Scenario 02 – Multiple Failed Remote Login Attempts

**Objective:** Identify repeated failed network logon attempts against a Windows endpoint.

| Attribute | Value |
|---|---|
| Data source | Windows Security |
| Event ID | 4625 – An account failed to log on |
| Logon type | 3 – Network |
| Threshold | At least 5 failed attempts |
| Time window | 5 minutes |
| Detection severity | HIGH |
| MITRE ATT&CK | T1110 – Brute Force |

**Detection SPL:**

```spl
search index=vm-win10 sourcetype="WinEventLog:Security"
earliest=-5m latest=now EventCode=4625
| rex field=_raw "(?s)Account For Which Logon Failed:.*?Account Name:\s+(?<TargetUserName>[^\r\n]+)"
| rex field=_raw "Logon Type:\s+(?<LogonType>\d+)"
| rex field=_raw "Source Network Address:\s+(?<SourceIp>[^\s]+)"
| where LogonType=3
| where isnotnull(SourceIp) AND SourceIp!="" AND SourceIp!="-"
| stats count AS FailedAttempts earliest(_time) AS FirstAttempt latest(_time) AS LastAttempt by host SourceIp TargetUserName
| where FailedAttempts >= 5
| eval _time=LastAttempt
| eval EventCode="4625"
| eval Detection_Name="Multiple Failed Remote Login Attempts"
| eval Severity="HIGH"
| eval MITRE_Technique="T1110"
| table _time host EventCode SourceIp TargetUserName FailedAttempts FirstAttempt LastAttempt Detection_Name Severity MITRE_Technique
```

**Investigation note:** Multiple failed logons may indicate password guessing, but they can also result from a misconfigured service, stale credentials, or repeated user errors. Review the source address, target account, event pattern, and related successful logons.

---

## 🔄 Workflow

1. Windows endpoint activity generates Sysmon and Windows Security events.
2. Splunk Universal Forwarder forwards the events to Splunk Enterprise.
3. Splunk indexes the events and evaluates the detection searches.
4. The Python pipeline retrieves matching events from the Splunk REST API.
5. The pipeline checks whether an event has already been analyzed.
6. Relevant event data is passed to the Gemini API for AI-assisted analysis.
7. The AI response is validated and stored with event context in SQLite.
8. Flask exposes the stored analysis through API endpoints.
9. Grafana retrieves data from the Flask API and Splunk and displays the monitoring dashboard.

### AI analysis output

The analyzer is designed to return structured fields including:

- `risk_score`
- `risk_level`
- `alert_name`
- `summary`
- `mitre_techniques`
- `recommended_actions`
- `confidence`

The AI prompt emphasizes evidence-based conclusions, uncertainty where evidence is insufficient, and proportionate recommendations. Detection severity and AI-assessed risk are separate concepts.

---

## 🧰 Technologies Used

| Technology | Role |
|---|---|
| Splunk Enterprise | SIEM, log indexing, search, and detection |
| Sysmon | Windows endpoint telemetry |
| Splunk Universal Forwarder | Endpoint log forwarding |
| Python | Pipeline orchestration and integration |
| Google Gemini API | AI-assisted security event analysis |
| SQLite | Persistent analysis history |
| Flask | REST API for analysis data |
| Grafana | Security monitoring dashboard |
| Infinity datasource | Connects Grafana to HTTP/JSON data sources |
| NetAlertX | Network device inventory |
| MITRE ATT&CK | Adversary technique reference |

---

## 📊 Screenshots

### 1. Encoded PowerShell Detection

![Encoded PowerShell Detection](docs/screenshots/encoded-powershell-detection.png)

### 2. Remote Brute-Force Detection

![Remote Brute-Force Detection](docs/screenshots/remote-brute-forced-detection.png)

### 3. Encoded PowerShell Alert

![Encoded PowerShell Alert](docs/screenshots/encoded-powershell-alert.png)

### 4. Remote Brute-Force Alert

![Remote Brute-Force Alert](docs/screenshots/remote-brute-forced-alert.png)

### 5. Grafana Dashboard

![Grafana Dashboard](docs/screenshots/grafana-dashboard.png)

---

## 🧪 Testing & Validation

The project includes unit tests for database and API behavior, along with Python compilation checks.

Previously recorded validation results:

| Validation | Result |
|---|---|
| Database unit tests | Passed |
| Flask API unit tests | Passed |
| Total unit tests | 9 passed |
| Python compile check | Passed |
| Detection search review | Completed |
| Dashboard JSON validation | Passed |

Run the unit tests from the repository root:

```bash
python -m unittest discover -s tests -v
```

Check Python source compilation:

```bash
python -m compileall -q scripts api tests
```

Validate the Grafana dashboard JSON:

```bash
python -m json.tool grafana/dashboard/homesoc-dashboard.json > /dev/null
```

These checks do not by themselves guarantee that every external integration is operational. Splunk, Gemini API credentials, Flask, Grafana datasources, and endpoint telemetry must be available for live end-to-end validation.

See [Testing and Validation](docs/testing-and-validation.md) for additional validation details.

---

## 📁 Repository Structure

```text
HomeSOC-AI-Powered-Security-Monitoring/
├── README.md
├── LICENSE
├── .gitignore
├── requirements.txt
├── .env.example
├── api/
│   └── app.py
├── database/
│   └── README.md
├── detections/
│   ├── scenario-01-encoded-powershell/
│   │   ├── detection.spl
│   │   ├── alert-configuration.md
│   │   └── investigation.md
│   └── scenario-02-remote-brute-force/
│       ├── detection.spl
│       ├── alert-configuration.md
│       └── investigation.md
├── docs/
│   ├── architecture/
│   │   └── homesoc-architecture.png
│   ├── screenshots/
│   │   ├── encoded-powershell-detection.png
│   │   ├── remote-brute-forced-detection.png
│   │   ├── encoded-powershell-alert.png
│   │   ├── remote-brute-forced-alert.png
│   │   └── grafana-dashboard.png
│   ├── lab-setup.md
│   ├── data-flow.md
│   └── testing-and-validation.md
├── grafana/
│   ├── dashboard/
│   │   └── homesoc-dashboard.json
│   └── README.md
├── scripts/
│   ├── run_pipeline.py
│   ├── fetch_splunk_events.py
│   ├── ai_analyzer.py
│   └── database.py
├── splunk/
│   ├── saved-searches/
│   │   ├── encoded-powershell.conf
│   │   └── remote-brute-force.conf
│   └── README.md
└── tests/
    ├── test_database.py
    ├── test_api.py
    └── test_detections.md
```

---

## 📚 Documentation

- [Lab Setup](docs/lab-setup.md) – Environment and setup notes.
- [Data Flow](docs/data-flow.md) – How data moves through HomeSOC.
- [Testing and Validation](docs/testing-and-validation.md) – Test approach and recorded validation.
- [Grafana Dashboard](grafana/README.md) – Dashboard and datasource notes.
- [Database](database/README.md) – SQLite storage notes.
- [Splunk](splunk/README.md) – Splunk integration notes.

---

## 🧠 Lessons Learned

- Effective detection depends on reliable endpoint telemetry and correctly configured log forwarding.
- Detection logic should be tested against the actual event structure available in the SIEM.
- A detection alert is an investigation starting point, not proof of compromise.
- AI-generated analysis should remain grounded in the supplied evidence and communicate uncertainty.
- Separating detection severity from AI risk assessment makes the output easier to interpret.
- Database deduplication helps prevent repeated analysis of the same event.
- Integrations require careful handling of credentials, API responses, network access, and datasource configuration.
- Documentation and repeatable tests are important parts of a usable SOC project.

---

## 🔐 Security & Disclaimer

This repository documents a controlled educational home lab. The detection scenarios are intended for authorized testing and defensive security learning.

- Do not commit `.env`, API keys, passwords, access tokens, or other secrets.
- Use `.env.example` as a template and supply credentials locally.
- Review screenshots, logs, sample events, and dashboard exports for personal or environment-specific information before publishing.
- Replace lab-specific IP addresses, hostnames, and datasource settings when adapting the project.
- AI output may be incomplete or incorrect. Validate findings using original telemetry and analyst judgment.
- Detection results are not a guarantee that an endpoint is compromised or safe.

---

## ⭐ Key Takeaway

HomeSOC demonstrates an end-to-end educational SOC workflow that combines SIEM-based detection, endpoint telemetry, AI-assisted analysis, persistent investigation history, and dashboard visualization. It provides a foundation for further learning in detection engineering, security operations, and automation.

---

**Built for learning and experimentation in defensive cybersecurity.**
