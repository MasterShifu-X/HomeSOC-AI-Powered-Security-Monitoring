# HomeSOC Database

## Overview

HomeSOC uses SQLite to store security events and their AI-assisted analysis results. The database is created locally by the Python application and is used to provide persistent analysis history to the Flask API and Grafana dashboard.

## Location

The application stores the database at:

```text
data/analysis_history.db
```

The database file is generated at runtime and should not be committed to the repository. The repository `.gitignore` excludes SQLite database files.

## Table

The application uses the `security_analysis` table.

The table stores information such as:

| Field | Purpose |
|---|---|
| `id` | Record identifier |
| `event_time` | Time associated with the source security event |
| `hostname` | Endpoint hostname |
| `event_id` | Windows event identifier |
| `process_image` | Process image when available |
| `command_line` | Process command line when available |
| `risk_score` | AI-assessed risk score |
| `risk_level` | AI-assessed risk level |
| `alert_name` | Analysis alert name |
| `summary` | AI-generated event summary |
| `mitre_techniques` | MITRE ATT&CK techniques returned by the analyzer |
| `recommended_actions` | Recommended investigation or response actions |
| `confidence` | Analyzer confidence value |
| `analyzed_at` | Time the event was analyzed |
| `detection_name` | Name of the detection that produced the event |
| `source_ip` | Source IP address when available |
| `target_user` | Target account when available |
| `failed_attempts` | Failed-attempt count when available |
| `first_attempt` | First observed attempt when available |
| `last_attempt` | Most recent observed attempt when available |
| `event_key` | Deduplication key for an analyzed event |

Some fields are scenario-dependent and may be empty for a particular event.

## Event deduplication

The pipeline uses an event key to check whether an event has already been analyzed. A unique partial index is used for non-null event keys, and database insertion uses `INSERT OR IGNORE` to avoid inserting duplicate analysis records.

## Application access

The database functions are implemented in:

```text
scripts/database.py
```

The Flask API reads stored analysis through the database module. The API exposes:

- `GET /api/health` — API health check.
- `GET /api/latest` — latest stored analysis.
- `GET /api/history?limit=50` — analysis history. The API accepts a limit from 1 to 500.

The Flask application is configured to bind to `127.0.0.1:5000` in the current lab setup.

## Testing

Database behavior is covered by:

```text
tests/test_database.py
```

Run the test suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

## Security and handling

- Do not commit `data/analysis_history.db`.
- Treat event records, usernames, IP addresses, and command lines as potentially sensitive.
- Review and sanitize lab data before sharing screenshots or exported records.
- Keep API credentials in the local `.env` file, not in the database documentation or source control.
