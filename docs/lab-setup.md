# HomeSOC Lab Setup

## 1. Overview

HomeSOC is a home-based Security Operations Center (SOC) laboratory
that integrates security event monitoring, detection, AI-powered
analysis, and centralized visualization.

The laboratory combines Splunk Enterprise, Python, Google Gemini API,
SQLite, Flask, Grafana, and NetAlertX.

## 2. Laboratory Environment

The development environment used for this project:

| Component | Configuration |
|---|---|
| Host Operating System | Ubuntu 24.04.5 LTS |
| Python | 3.12.3 |
| SIEM Platform | Splunk Enterprise |
| Endpoint Operating System | Windows 10 VM |
| Endpoint Telemetry | Sysmon and Windows Security Logs |
| AI Analysis | Google Gemini API |
| Backend | Python and Flask |
| Database | SQLite |
| Visualization | Grafana |
| Network Monitoring | NetAlertX |
| Datasource Integration | Grafana Infinity |

## 3. Architecture Components

### 3.1 Windows Endpoint

A Windows 10 virtual machine acts as the monitored endpoint.

The endpoint generates security telemetry, including:

- Sysmon process creation events.
- Windows Security authentication events.
- Failed remote login attempts.

### 3.2 Splunk Enterprise

Splunk Enterprise collects and indexes Windows endpoint logs.

It is responsible for searching security events and identifying
suspicious activities through detection queries.

The laboratory uses the following Splunk ports:

- 8000: Splunk Web.
- 8089: Splunk Management API.
- 9997: Splunk receiving port.

### 3.3 Python Backend

The Python backend retrieves detection results from Splunk,
processes security events, and coordinates AI analysis.

The main scripts are:

- `run_pipeline.py`: Main detection and analysis pipeline.
- `fetch_splunk_events.py`: Retrieves events from Splunk.
- `ai_analyzer.py`: Performs AI-powered security analysis.
- `database.py`: Manages SQLite storage.

### 3.4 Google Gemini API

The Gemini API analyzes security events and provides contextual
security assessments.

The analysis includes:

- Risk score and risk level.
- Alert name and summary.
- MITRE ATT&CK techniques.
- Recommended response actions.
- Analysis confidence.

### 3.5 SQLite Database

SQLite stores the results of security event analysis.

The database is created locally at:

`data/analysis_history.db`

The database file is excluded from the public repository.

### 3.6 Flask API

The Flask application exposes analysis data through REST endpoints.

The current application provides:

- `/api/health`
- `/api/latest`
- `/api/history`

The API listens locally on `127.0.0.1:5000`.

### 3.7 Grafana

Grafana provides centralized visualization of security monitoring
and AI analysis results.

The dashboard includes Windows security events, Sysmon activity,
AI risk assessments, analysis history, and network inventory.

### 3.8 NetAlertX

NetAlertX provides network device inventory and monitoring.

Its information is integrated into the Grafana dashboard.

## 4. Python Environment Setup

Create and activate a Python virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install the required dependencies:

```bash
pip install -r requirements.txt
```

## 5. Environment Configuration

Create a local environment file:

```bash
cp .env.example .env
```

Configure the following variables in `.env`:

```dotenv
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-3.5-flash-lite

SPLUNK_HOST=localhost
SPLUNK_PORT=8089
SPLUNK_INDEX=vm-win10
SPLUNK_USERNAME=your_splunk_username
SPLUNK_PASSWORD=your_splunk_password
```

Replace the placeholder values with valid credentials for your
own laboratory environment.

Never commit `.env` or expose API keys and passwords.

## 6. Grafana Dashboard Setup

The dashboard export is available at:

`grafana/dashboard/homesoc-dashboard.json`

To use the dashboard:

1. Install the Grafana Infinity datasource plugin.
2. Configure the required datasources.
3. Import the dashboard JSON.
4. Update datasource references if necessary.
5. Verify that the panels can retrieve data.

Refer to `grafana/README.md` for additional dashboard information.

## 7. Running the Application

Run the main security analysis pipeline:

```bash
python -m scripts.run_pipeline
```

Start the Flask API:

```bash
python api/app.py
```

The API is available locally at:

`http://127.0.0.1:5000`

## 8. Security Considerations

- Use a dedicated Windows virtual machine for security testing.
- Keep API keys and credentials in the local `.env` file.
- Do not publish local databases or sensitive event records.
- Restrict access to Splunk, Grafana, and backend services.
- Perform security simulations only in authorized environments.

## 9. Notes

This documentation describes the original HomeSOC laboratory
environment. Network addresses, credentials, service configurations,
and datasource references may need adjustment when deploying
the project on another machine.
