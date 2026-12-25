import os
import json
import requests

from dotenv import load_dotenv
from requests.auth import HTTPBasicAuth
from urllib3.exceptions import InsecureRequestWarning

load_dotenv()

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

HOST = os.getenv("SPLUNK_HOST", "localhost")
PORT = os.getenv("SPLUNK_PORT", "8089")
USERNAME = os.getenv("SPLUNK_USERNAME")
PASSWORD = os.getenv("SPLUNK_PASSWORD")
INDEX = os.getenv("SPLUNK_INDEX", "vm-win10")

if not USERNAME or not PASSWORD:
	raise ValueError("Splunk credentials are missing.")

URL = f"https://{HOST}:{PORT}/services/search/jobs/export"

spl_query = f"""
search index={INDEX}
sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(EventCode=1 OR EventCode=3 OR EventCode=7 OR EventCode=8 OR EventCode=10 OR EventCode=11 OR EventCode=12 OR EventCode=13 OR EventCode=14 OR EventCode=22 OR EventCode=23 OR EventCode=25)
| sort - _time
| head 100
| table _time host EventCode Image CommandLine ParentImage User TargetFilename ProcessId ProcessGuid DestinationIp DestinationPort DestinationHostname QueryName Hashes
"""

response = requests.post(
	URL,
	data={
		"search": spl_query,
		"output_mode": "json"
	},
	auth=HTTPBasicAuth(USERNAME, PASSWORD),
	verify=False,
	timeout=60
)

response.raise_for_status()

events = []

for line in response.text.splitlines():
	if not line.strip():
		continue

	record = json.loads(line)

	if "result" in record:
		events.append(record["result"])

print("=" * 55)
print("HOMESOC - SPLUNK EVENT COLLECTION")
print("=" * 55)

print(f"\nEvents retrieved: {len(events)}")

for number, event in enumerate(events, start=1):
	print(f"\n--- EVENT {number} ---")
	print(json.dumps(event, indent=4))

print("\nCollection completed.")

