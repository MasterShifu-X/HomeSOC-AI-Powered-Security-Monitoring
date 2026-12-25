import os
import json
import hashlib
import requests

from dotenv import load_dotenv
from requests.auth import HTTPBasicAuth
from urllib3.exceptions import InsecureRequestWarning

from scripts.ai_analyzer import analyze_event
from scripts.database import save_analysis, analysis_exists

load_dotenv()

HOST = os.getenv("SPLUNK_HOST", "localhost")
PORT = os.getenv("SPLUNK_PORT", "8089")
USERNAME = os.getenv("SPLUNK_USERNAME")
PASSWORD = os.getenv("SPLUNK_PASSWORD")
INDEX = os.getenv("SPLUNK_INDEX", "vm-win10")
URL = f"https://{HOST}:{PORT}/services/search/jobs/export"

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)


def fetch_splunk_events(spl_query):
    """Run an SPL query through Splunk's export endpoint."""
    if not USERNAME or not PASSWORD:
        raise ValueError("SPLUNK_USERNAME or SPLUNK_PASSWORD is missing from .env")

    response = requests.post(
        URL,
        data={"search": spl_query, "output_mode": "json"},
        auth=HTTPBasicAuth(USERNAME, PASSWORD),
        verify=False,
        timeout=60,
    )
    response.raise_for_status()

    events = []
    for line in response.text.splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if "result" in record:
            events.append(record["result"])
    return events


def fetch_sysmon_events():
    """Scenario 01: suspicious encoded PowerShell execution."""
    spl_query = f"""
        search index={INDEX}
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
    """
    return fetch_splunk_events(spl_query)


def fetch_bruteforce_events():
    """Scenario 02: 5+ failed remote logons per source/account in 5 minutes."""
    spl_query = f"""
        search index={INDEX} sourcetype="WinEventLog:Security"
        earliest=-5m latest=now EventCode=4625
        | rex field=_raw "(?s)Account For Which Logon Failed:.*?Account Name:\\s+(?<TargetUserName>[^\\r\\n]+)"
        | rex field=_raw "Logon Type:\\s+(?<LogonType>\\d+)"
        | rex field=_raw "Source Network Address:\\s+(?<SourceIp>[^\\s]+)"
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
    """
    return fetch_splunk_events(spl_query)


def sanitize_event(event):
    """Generalize endpoint identity before sending event evidence to Gemini."""
    sanitized = dict(event)
    sanitized["host"] = "WINDOWS-ENDPOINT"

    if sanitized.get("User"):
        sanitized["User"] = "STANDARD_WINDOWS_USER"

    for field in ("Image", "ParentImage", "TargetFilename", "CommandLine"):
        value = sanitized.get(field)
        if isinstance(value, str):
            sanitized[field] = value.replace(
                r"C:\Users\RUL", r"C:\Users\<USER>"
            )
    return sanitized


def make_event_key(event):
    """Avoid analyzing the same event repeatedly on overlapping scheduled searches."""
    detection = str(event.get("Detection_Name", "UNKNOWN"))
    host = str(event.get("host", ""))
    event_code = str(event.get("EventCode", ""))

    if event_code == "4625":
        identity = "|".join((
            host,
            str(event.get("SourceIp", "")),
            str(event.get("TargetUserName", "")),
            str(event.get("LastAttempt", event.get("_time", ""))),
        ))
    else:
        identity = "|".join((
            host,
            str(event.get("ProcessGuid", "")),
            str(event.get("_time", "")),
            str(event.get("ProcessId", "")),
        ))

    return hashlib.sha256(
        f"{detection}|{identity}".encode("utf-8")
    ).hexdigest()


def process_events(events, scenario_label):
    processed = 0
    skipped = 0

    for event in events:
        event_key = make_event_key(event)

        if analysis_exists(event_key):
            skipped += 1
            print(f"Skipping previously analyzed event: {event.get('Detection_Name')}")
            continue

        safe_event = sanitize_event(event)

        print("\n" + "-" * 60)
        print(f"Scenario: {scenario_label}")
        print(f"Detection: {event.get('Detection_Name', 'Unknown')}")
        print(f"Event ID: {event.get('EventCode', 'Unknown')}")

        if str(event.get("EventCode")) == "4625":
            print(f"Source IP: {event.get('SourceIp')}")
            print(f"Target account: {event.get('TargetUserName')}")
            print(f"Failed attempts in 5 minutes: {event.get('FailedAttempts')}")

        print("\nSending sanitized event to Gemini...")
        analysis = analyze_event(safe_event)

        print("\nGEMINI ANALYSIS RESULT:")
        print(json.dumps(analysis, indent=4))

        record_id = save_analysis(event, analysis, event_key=event_key)
        if record_id is not None:
            print(f"\nAnalysis saved to SQLite. Record ID: {record_id}")
            processed += 1
        else:
            print("\nAnalysis already stored; duplicate record not created.")
            skipped += 1

    return processed, skipped


def main():
    print("=" * 60)
    print("HOMESOC - MULTI-SCENARIO AI SECURITY ANALYSIS PIPELINE")
    print("=" * 60)

    total_processed = 0
    total_skipped = 0

    print("\n[Scenario 01] Fetching encoded PowerShell detections...")
    sysmon_events = fetch_sysmon_events()
    print(f"Scenario 01 events retrieved: {len(sysmon_events)}")
    processed, skipped = process_events(
        sysmon_events, "Suspicious Encoded PowerShell Execution"
    )
    total_processed += processed
    total_skipped += skipped

    print("\n[Scenario 02] Fetching remote brute-force detections...")
    brute_force_events = fetch_bruteforce_events()
    print(f"Scenario 02 detections retrieved: {len(brute_force_events)}")
    processed, skipped = process_events(
        brute_force_events, "Multiple Failed Remote Login Attempts"
    )
    total_processed += processed
    total_skipped += skipped

    print("\n" + "=" * 60)
    print("PIPELINE SUMMARY")
    print(f"New analyses saved: {total_processed}")
    print(f"Previously analyzed / skipped: {total_skipped}")
    print("Pipeline execution completed.")
    print("=" * 60)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"\nPipeline failed: {error}")
        raise
