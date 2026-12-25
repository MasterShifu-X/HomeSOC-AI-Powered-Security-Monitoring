import sqlite3
import os
import json

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
DATABASE_PATH = os.path.join(DATA_DIR, "analysis_history.db")

def get_connection():
    os.makedirs(DATA_DIR, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    """
    Create the original table if needed and add Scenario 02 columns
    without deleting or rewriting existing analysis records.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_analysis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT,
            hostname TEXT,
            event_id TEXT,
            process_image TEXT,
            command_line TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            alert_name TEXT,
            summary TEXT,
            mitre_techniques TEXT,
            recommended_actions TEXT,
            confidence TEXT,
            analyzed_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    existing_columns = {
        row["name"]
        for row in cursor.execute("PRAGMA table_info(security_analysis)").fetchall()
    }

    new_columns = {
        "detection_name": "TEXT",
        "source_ip": "TEXT",
        "target_user": "TEXT",
        "failed_attempts": "INTEGER",
        "first_attempt": "TEXT",
        "last_attempt": "TEXT",
        "event_key": "TEXT",
    }

    for column_name, column_type in new_columns.items():
        if column_name not in existing_columns:
            cursor.execute(
                f"ALTER TABLE security_analysis ADD COLUMN {column_name} {column_type}"
            )

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_security_analysis_event_key
        ON security_analysis(event_key)
        WHERE event_key IS NOT NULL
    """)

    connection.commit()
    connection.close()


def analysis_exists(event_key):
    if not event_key:
        return False

    initialize_database()
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        "SELECT 1 FROM security_analysis WHERE event_key = ? LIMIT 1",
        (event_key,),
    )
    exists = cursor.fetchone() is not None
    connection.close()
    return exists


def save_analysis(event, analysis, event_key=None):
    initialize_database()

    event_code = str(event.get("EventCode", ""))
    event_time = (
        event.get("LastAttempt")
        or event.get("_time")
        or event.get("FirstAttempt")
    )

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO security_analysis (
            event_time, hostname, event_id, process_image, command_line,
            risk_score, risk_level, alert_name, summary, mitre_techniques,
            recommended_actions, confidence, detection_name, source_ip,
            target_user, failed_attempts, first_attempt, last_attempt, event_key
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event_time,
        event.get("host"),
        event_code,
        event.get("Image"),
        event.get("CommandLine"),
        analysis.get("risk_score"),
        analysis.get("risk_level"),
        analysis.get("alert_name"),
        analysis.get("summary"),
        json.dumps(analysis.get("mitre_techniques", [])),
        json.dumps(analysis.get("recommended_actions", [])),
        analysis.get("confidence"),
        event.get("Detection_Name"),
        event.get("SourceIp"),
        event.get("TargetUserName"),
        event.get("FailedAttempts"),
        event.get("FirstAttempt"),
        event.get("LastAttempt"),
        event_key,
    ))

    connection.commit()
    record_id = cursor.lastrowid if cursor.rowcount == 1 else None
    connection.close()
    return record_id


def get_latest_analysis():
    initialize_database()
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("""
        SELECT *
        FROM security_analysis
        ORDER BY analyzed_at DESC, id DESC
        LIMIT 1
    """)
    result = cursor.fetchone()
    connection.close()
    return dict(result) if result else None


def get_analysis_history(limit=50):
    initialize_database()
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("""
        SELECT *
        FROM security_analysis
        ORDER BY analyzed_at DESC, id DESC
        LIMIT ?
    """, (limit,))
    result = cursor.fetchall()
    connection.close()
    return [dict(row) for row in result]


# Apply additive migration when the module is imported.
initialize_database()
